package local.aix.totp.service;

import local.aix.totp.model.TotpAccount;
import local.aix.totp.repository.TotpAccountRepository;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/** TOTP account CRUD. Secrets are decrypted in memory only and never returned to a client. */
@Service
public class TotpService {
    private final TotpAccountRepository repository;
    private final CryptoService crypto;

    public TotpService(TotpAccountRepository repository, CryptoService crypto) {
        this.repository = repository;
        this.crypto = crypto;
    }

    public record AccountView(String uuid, String label, String issuer, String algorithm, int digits,
                              int period, String code, long expiresAt, int remainingSeconds,
                              long createdAt) {
    }

    /** Non-secret metadata extracted from an otpauth URI, used to preview QR / link imports. */
    public record UriPreview(String label, String issuer, String algorithm, int digits, int period) {
    }

    /** Sensitive export view: secret is returned only from the dedicated export endpoint. */
    public record ExportView(String uuid, String label, String issuer, String secret, String algorithm,
                             int digits, int period) {
    }

    private record ParsedSecret(byte[] secret, String label, String issuer, String algorithm,
                                int digits, int period) {
    }

    public UriPreview previewUri(String uri) {
        if (uri == null || uri.isBlank()) {
            throw new IllegalArgumentException("请填写 otpauth:// 设置链接");
        }
        Map<String, String> query = parseQuery(uri);
        String path = uriPath(uri);
        String label = path;
        String issuer = query.get("issuer");
        int colon = path.indexOf(':');
        if (colon > 0) {
            if (issuer == null || issuer.isBlank()) {
                issuer = path.substring(0, colon);
            }
            label = path.substring(colon + 1);
        }
        return new UriPreview(label, issuer == null ? "" : issuer,
                TotpGenerator.normalizeAlgorithm(query.get("algorithm")),
                TotpGenerator.normalizeDigits(optionalInt(query.get("digits"))),
                TotpGenerator.normalizePeriod(optionalInt(query.get("period"))));
    }

    public List<AccountView> list(long instanceId) {
        long now = System.currentTimeMillis();
        return repository.findByInstanceId(instanceId).stream().map(account -> toView(account, now)).toList();
    }

    public AccountView create(long instanceId, String label, String issuer, String secret,
                              String uri, Integer digits, Integer period, String algorithm) {
        ParsedSecret parsed = parseInput(label, issuer, secret, uri, digits, period, algorithm);
        CryptoService.Encrypted encrypted = crypto.encrypt(parsed.secret());
        String uuid = UUID.randomUUID().toString();
        repository.insert(instanceId, uuid, parsed.label(), parsed.issuer(), encrypted.iv(),
                encrypted.ciphertext(), parsed.algorithm(), parsed.digits(), parsed.period(),
                System.currentTimeMillis());
        TotpAccount account = repository.findByUuidAndInstanceId(uuid, instanceId);
        if (account == null) {
            throw new IllegalStateException("账号保存失败");
        }
        return toView(account, System.currentTimeMillis());
    }

    public void update(long instanceId, String uuid, String label, String issuer) {
        TotpAccount existing = repository.findByUuidAndInstanceId(uuid, instanceId);
        if (existing == null) {
            throw new IllegalArgumentException("账号不存在");
        }
        String newLabel = label == null || label.isBlank() ? existing.label() : label.trim();
        String newIssuer = issuer == null ? existing.issuer() : issuer.trim();
        repository.updateLabel(instanceId, uuid, newLabel, newIssuer, System.currentTimeMillis());
    }

    public ExportView export(long instanceId, String uuid) {
        TotpAccount account = repository.findByUuidAndInstanceId(uuid, instanceId);
        if (account == null) {
            throw new IllegalArgumentException("账号不存在");
        }
        byte[] secret = crypto.decrypt(account.iv(), account.ciphertext());
        try {
            return new ExportView(account.uuid(), account.label(), account.issuer(),
                    Base32.encode(secret), account.algorithm(), account.digits(), account.period());
        } finally {
            java.util.Arrays.fill(secret, (byte) 0);
        }
    }

    private AccountView toView(TotpAccount account, long now) {
        byte[] secret = crypto.decrypt(account.iv(), account.ciphertext());
        TotpGenerator.Code code = TotpGenerator.generate(secret, account.algorithm(),
                account.digits(), account.period(), now);
        return new AccountView(account.uuid(), account.label(), account.issuer(),
                account.algorithm(), account.digits(), account.period(), code.value(),
                code.expiresAt(), code.remainingSeconds(), account.createdAt());
    }

    private ParsedSecret parseInput(String label, String issuer, String secret, String uri,
                                    Integer digits, Integer period, String algorithm) {
        String finalLabel = label == null ? "" : label.trim();
        String finalIssuer = issuer == null ? "" : issuer.trim();
        String rawSecret = secret;
        Integer finalDigits = digits;
        Integer finalPeriod = period;
        String finalAlgorithm = algorithm;

        if (uri != null && !uri.isBlank()) {
            Map<String, String> query = parseQuery(uri);
            rawSecret = query.get("secret");
            if (finalLabel.isEmpty()) {
                String path = uriPath(uri);
                int colon = path.indexOf(':');
                if (colon > 0) {
                    if (finalIssuer.isEmpty()) {
                        finalIssuer = path.substring(0, colon);
                    }
                    finalLabel = path.substring(colon + 1);
                } else {
                    finalLabel = path;
                }
            }
            if (finalIssuer.isEmpty()) {
                finalIssuer = query.get("issuer");
            }
            if (finalDigits == null && query.get("digits") != null) {
                finalDigits = Integer.valueOf(query.get("digits"));
            }
            if (finalPeriod == null && query.get("period") != null) {
                finalPeriod = Integer.valueOf(query.get("period"));
            }
            if (finalAlgorithm == null) {
                finalAlgorithm = query.get("algorithm");
            }
        }
        if (rawSecret == null || rawSecret.isBlank()) {
            throw new IllegalArgumentException("请填写 Base32 密钥或 otpauth:// 链接");
        }
        if (finalLabel.isEmpty()) {
            throw new IllegalArgumentException("请填写账号名称");
        }
        return new ParsedSecret(Base32.decode(rawSecret), finalLabel,
                finalIssuer == null ? "" : finalIssuer,
                TotpGenerator.normalizeAlgorithm(finalAlgorithm),
                TotpGenerator.normalizeDigits(finalDigits),
                TotpGenerator.normalizePeriod(finalPeriod));
    }

    private static Integer optionalInt(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return Integer.valueOf(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("设置链接中的数字参数格式错误");
        }
    }

    private static Map<String, String> parseQuery(String uri) {
        Map<String, String> values = new HashMap<>();
        URI parsed;
        try {
            parsed = URI.create(uri.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("otpauth 链接格式错误");
        }
        if (!"otpauth".equalsIgnoreCase(parsed.getScheme()) || !"totp".equalsIgnoreCase(parsed.getHost())) {
            throw new IllegalArgumentException("仅支持 otpauth://totp/ 链接");
        }
        String rawQuery = parsed.getRawQuery();
        if (rawQuery == null) {
            return values;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            String name = eq < 0 ? pair : pair.substring(0, eq);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            try {
                values.put(name.toLowerCase(Locale.ROOT), URLDecoder.decode(value, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("otpauth 链接参数编码错误");
            }
        }
        return values;
    }

    private static String uriPath(String uri) {
        String path = URI.create(uri.trim()).getPath();
        if (path == null) {
            return "";
        }
        while (path.startsWith("/")) {
            path = path.substring(1);
        }
        try {
            return URLDecoder.decode(path, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return path;
        }
    }
}
