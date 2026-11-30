package local.aix.totp.security;

import local.aix.totp.config.AppProperties;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.concurrent.atomic.AtomicLong;

/** Replay protection shared by webhook, signed entry and open API requests. */
@Service
public class NonceService {
    private final JdbcTemplate jdbc;
    private final AppProperties props;
    private final AtomicLong lastCleanup = new AtomicLong(0);

    public NonceService(JdbcTemplate jdbc, AppProperties props) {
        this.jdbc = jdbc;
        this.props = props;
    }

    /** @return false when this nonce has already been used in the given scope. */
    public boolean consume(String scope, String nonce) {
        if (nonce == null || nonce.isBlank()) {
            return false;
        }
        long now = System.currentTimeMillis();
        try {
            jdbc.update("INSERT INTO aix_used_nonce(scope, nonce, used_at) VALUES(?,?,?)",
                    scope, nonce, now);
        } catch (DuplicateKeyException e) {
            return false;
        }
        cleanup(now);
        return true;
    }

    private void cleanup(long now) {
        long previous = lastCleanup.get();
        if (now - previous < 60_000L || !lastCleanup.compareAndSet(previous, now)) {
            return;
        }
        long threshold = now - (long) props.getNonceTtlHours() * 3_600_000L;
        jdbc.update("DELETE FROM aix_used_nonce WHERE used_at < ?", threshold);
    }
}
