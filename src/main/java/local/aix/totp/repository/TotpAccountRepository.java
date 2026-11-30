package local.aix.totp.repository;

import local.aix.totp.model.TotpAccount;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Repository;

import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.List;

@Repository
public class TotpAccountRepository {
    private static final String COLUMNS =
            "id, instance_id, account_uuid, label, issuer, secret_iv, secret_ciphertext, "
                    + "algorithm, digits, period, created_at, updated_at";

    private final JdbcTemplate jdbc;
    private final RowMapper<TotpAccount> mapper = (rs, row) -> new TotpAccount(
            rs.getLong("id"),
            rs.getLong("instance_id"),
            rs.getString("account_uuid"),
            rs.getString("label"),
            rs.getString("issuer"),
            rs.getBytes("secret_iv"),
            rs.getBytes("secret_ciphertext"),
            rs.getString("algorithm"),
            rs.getInt("digits"),
            rs.getInt("period"),
            rs.getLong("created_at"),
            rs.getLong("updated_at"));

    public TotpAccountRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public long insert(long instanceId, String uuid, String label, String issuer, byte[] iv,
                       byte[] ciphertext, String algorithm, int digits, int period, long now) {
        KeyHolder keyHolder = new GeneratedKeyHolder();
        jdbc.update(connection -> {
            PreparedStatement ps = connection.prepareStatement(
                    "INSERT INTO aix_totp_account(instance_id, account_uuid, label, issuer, secret_iv, "
                            + "secret_ciphertext, algorithm, digits, period, created_at, updated_at) "
                            + "VALUES (?,?,?,?,?,?,?,?,?,?,?)", Statement.RETURN_GENERATED_KEYS);
            ps.setLong(1, instanceId);
            ps.setString(2, uuid);
            ps.setString(3, label);
            ps.setString(4, issuer);
            ps.setBytes(5, iv);
            ps.setBytes(6, ciphertext);
            ps.setString(7, algorithm);
            ps.setInt(8, digits);
            ps.setInt(9, period);
            ps.setLong(10, now);
            ps.setLong(11, now);
            return ps;
        }, keyHolder);
        Number key = keyHolder.getKey();
        return key == null ? 0L : key.longValue();
    }

    public List<TotpAccount> findByInstanceId(long instanceId) {
        return jdbc.query("SELECT " + COLUMNS + " FROM aix_totp_account WHERE instance_id = ? ORDER BY id DESC",
                mapper, instanceId);
    }

    public TotpAccount findByUuidAndInstanceId(String uuid, long instanceId) {
        List<TotpAccount> values = jdbc.query(
                "SELECT " + COLUMNS + " FROM aix_totp_account WHERE account_uuid = ? AND instance_id = ?",
                mapper, uuid, instanceId);
        return values.isEmpty() ? null : values.get(0);
    }

    public void updateLabel(long instanceId, String uuid, String label, String issuer, long now) {
        jdbc.update("UPDATE aix_totp_account SET label = ?, issuer = ?, updated_at = ? "
                        + "WHERE instance_id = ? AND account_uuid = ?",
                label, issuer, now, instanceId, uuid);
    }

    public void delete(long instanceId, String uuid) {
        jdbc.update("DELETE FROM aix_totp_account WHERE instance_id = ? AND account_uuid = ?", instanceId, uuid);
    }
}
