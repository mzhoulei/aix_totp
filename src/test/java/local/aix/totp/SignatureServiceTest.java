package local.aix.totp;

import local.aix.totp.config.AppProperties;
import local.aix.totp.security.NonceService;
import local.aix.totp.security.SecurityAlertService;
import local.aix.totp.security.SignatureService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SignatureServiceTest {
    private static final String KEY_BASE64 = "dGVzdC1zaWduaW5nLWtleS1tb3JlLXRoYW4tc2l4dGVlbi1ieXRlcyE=";

    @Mock
    private NonceService nonces;
    @Mock
    private SecurityAlertService alerts;

    private SignatureService service;
    private String timestamp;

    @BeforeEach
    void setUp() {
        AppProperties props = new AppProperties();
        props.setSigningKey(KEY_BASE64);
        props.setSigningKeyFormat("base64");
        props.setTotpStorageKey("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        props.setPublicOrigin("http://127.0.0.1:8080");
        props.setAppId("aixlong-test-app");
        props.init();
        service = new SignatureService(props, nonces, alerts);
        timestamp = String.valueOf(System.currentTimeMillis());
    }

    @Test
    void webhookSignatureUsesRawBytes() {
        String body = "{\"eventType\":\"CONFIG_CHECK\",\"appId\":\"a\",\"appName\":\"n\",\"checkId\":\"c\"}";
        String nonce = "webhook-nonce-1";
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/webhook/aixlong");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.addHeader("X-Aixlong-Timestamp", timestamp);
        request.addHeader("X-Aixlong-Nonce", nonce);
        request.addHeader("X-Aixlong-Signature", sign(timestamp + "\n" + nonce + "\n" + body));
        when(nonces.consume(eq("webhook"), eq(nonce))).thenReturn(true);

        assertTrue(service.verifyWebhook(request, body.getBytes(StandardCharsets.UTF_8)));
        verify(nonces).consume("webhook", nonce);
    }

    @Test
    void webhookRejectsModifiedBodyWithoutReusingNonce() {
        String body = "{\"eventType\":\"CONFIG_CHECK\"}";
        String nonce = "webhook-nonce-2";
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/webhook/aixlong");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.addHeader("X-Aixlong-Timestamp", timestamp);
        request.addHeader("X-Aixlong-Nonce", nonce);
        request.addHeader("X-Aixlong-Signature", sign(timestamp + "\n" + nonce + "\n" + body + " "));

        assertFalse(service.verifyWebhook(request, body.getBytes(StandardCharsets.UTF_8)));
        verify(nonces, never()).consume(anyString(), anyString());
        verify(alerts).record(eq("WEBHOOK_SIGNATURE_INVALID"), anyString(), eq(request));
    }

    @Test
    void webhookRejectsOldTimestamp() {
        String body = "{}";
        String nonce = "webhook-nonce-3";
        String old = String.valueOf(System.currentTimeMillis() - 10 * 60 * 1000L);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/webhook/aixlong");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        request.addHeader("X-Aixlong-Timestamp", old);
        request.addHeader("X-Aixlong-Nonce", nonce);
        request.addHeader("X-Aixlong-Signature", sign(old + "\n" + nonce + "\n" + body));

        assertFalse(service.verifyWebhook(request, body.getBytes(StandardCharsets.UTF_8)));
        verify(nonces, never()).consume(anyString(), anyString());
    }

    @Test
    void entrySignatureUsesFixedParameterOrder() {
        String nonce = "entry-nonce-1";
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/enter");
        request.setParameter("platformAppId", "aixlong-test-app");
        request.setParameter("platformInstanceId", "i-1");
        request.setParameter("platformOrderNo", "o-1");
        request.setParameter("platformUserNo", "u-1");
        request.setParameter("platformEntry", "app");
        request.setParameter("timestamp", timestamp);
        request.setParameter("nonce", nonce);
        request.setParameter("signature", sign("aixlong-test-app\ni-1\no-1\nu-1\napp\n" + timestamp + "\n" + nonce));
        when(nonces.consume(eq("entry"), eq(nonce))).thenReturn(true);

        assertTrue(service.verifyEntry(request));
    }

    @Test
    void openApiKeepsTrailingEmptyLineForGet() {
        String nonce = "openapi-nonce-1";
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/openapi/instances/i-1");
        request.addHeader("X-Aixlong-App-Id", "aixlong-test-app");
        request.addHeader("X-Aixlong-Timestamp", timestamp);
        request.addHeader("X-Aixlong-Nonce", nonce);
        request.addHeader("X-Aixlong-Signature", sign("GET\n/api/openapi/instances/i-1\n\n"
                + timestamp + "\n" + nonce + "\n"));
        when(nonces.consume(eq("openapi"), eq(nonce))).thenReturn(true);

        assertTrue(service.verifyOpenApi(request, new byte[0]));
    }

    private static String sign(String material) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(Base64.getDecoder().decode(KEY_BASE64), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(material.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
