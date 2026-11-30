package local.aix.totp;

import local.aix.totp.config.AppProperties;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SigningKeyFormatTest {
    private static final String HEX_LOOKING_RAW_KEY = "0123456789abcdef0123456789abcdef01234567";
    private static final String TOTP_KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    @Test
    void autoKeepsHexLookingSecretAsRawBytes() {
        AppProperties props = new AppProperties();
        props.setSigningKey(HEX_LOOKING_RAW_KEY);
        props.setSigningKeyFormat("auto");
        props.setTotpStorageKey(TOTP_KEY);
        props.init();

        assertArrayEquals(HEX_LOOKING_RAW_KEY.getBytes(StandardCharsets.UTF_8),
                props.getSigningKeyBytes());
    }

    @Test
    void autoWebhookSignatureUsesTheLiteralHexSecret() throws Exception {
        AppProperties props = new AppProperties();
        props.setSigningKey(HEX_LOOKING_RAW_KEY);
        props.setSigningKeyFormat("auto");
        props.setTotpStorageKey(TOTP_KEY);
        props.init();

        String timestamp = "1796049467830";
        String nonce = "4a60ebb3440f4594bc4dc37c6569690d";
        String body = "{\"eventType\":\"CONFIG_CHECK\",\"appId\":58,\"appName\":\"x\",\"checkId\":\"c\"}";
        String material = timestamp + "\n" + nonce + "\n" + body;

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(props.getSigningKeyBytes(), "HmacSHA256"));
        String expected = Base64.getEncoder().encodeToString(
                mac.doFinal(material.getBytes(StandardCharsets.UTF_8)));

        Mac literal = Mac.getInstance("HmacSHA256");
        literal.init(new SecretKeySpec(HEX_LOOKING_RAW_KEY.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String actual = Base64.getEncoder().encodeToString(
                literal.doFinal(material.getBytes(StandardCharsets.UTF_8)));

        assertEquals(expected, actual);
    }

    @Test
    void explicitBase64StillDecodesGenuineBase64Secret() {
        AppProperties props = new AppProperties();
        props.setSigningKey("dGVzdC1zaWduaW5nLWtleS1tb3JlLXRoYW4tc2l4dGVlbi1ieXRlcyE=");
        props.setSigningKeyFormat("base64");
        props.setTotpStorageKey(TOTP_KEY);
        props.init();

        assertEquals(41, props.getSigningKeyBytes().length);
    }
}
