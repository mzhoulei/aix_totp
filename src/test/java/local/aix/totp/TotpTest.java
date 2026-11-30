package local.aix.totp;

import local.aix.totp.config.AppProperties;
import local.aix.totp.service.Base32;
import local.aix.totp.service.CryptoService;
import local.aix.totp.service.ExpireTimeParser;
import local.aix.totp.service.TotpGenerator;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TotpTest {

    @Test
    void rfc6238Sha1Vectors() {
        byte[] secret = "12345678901234567890".getBytes(StandardCharsets.US_ASCII);
        assertEquals("94287082", TotpGenerator.generate(secret, "SHA1", 8, 30, 59_000L).value());
        assertEquals("07081804", TotpGenerator.generate(secret, "SHA1", 8, 30, 1_111_111_109_000L).value());
        assertEquals("14050471", TotpGenerator.generate(secret, "SHA1", 8, 30, 1_111_111_110_000L).value());
    }

    @Test
    void base32Decoding() {
        byte[] decoded = Base32.decode("JBSW Y3DP EHPK 3PXP");
        assertEquals(10, decoded.length);
        assertArrayEquals(new byte[]{0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, (byte) 0xDE,
                (byte) 0xAD, (byte) 0xBE, (byte) 0xEF}, decoded);
        assertThrows(IllegalArgumentException.class, () -> Base32.decode("not-base32!"));
    }

    @Test
    void aesGcmRoundTrip() {
        AppProperties props = new AppProperties();
        props.setSigningKey("dGVzdC1zaWduaW5nLWtleS1tb3JlLXRoYW4tc2l4dGVlbi1ieXRlcyE=");
        props.setTotpStorageKey("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        props.init();
        CryptoService crypto = new CryptoService(props);
        byte[] secret = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
        CryptoService.Encrypted encrypted = crypto.encrypt(secret);
        assertArrayEquals(secret, crypto.decrypt(encrypted.iv(), encrypted.ciphertext()));
        assertNotEquals(0, encrypted.ciphertext().length - secret.length);
        assertThrows(RuntimeException.class, () -> crypto.decrypt(encrypted.iv(),
                new byte[]{1, 2, 3, 4, 5}));
    }

    @Test
    void expireTimeFormats() throws Exception {
        AppProperties props = new AppProperties();
        props.setSigningKey("dGVzdC1zaWduaW5nLWtleS1tb3JlLXRoYW4tc2l4dGVlbi1ieXRlcyE=");
        props.setTotpStorageKey("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        props.init();
        ExpireTimeParser parser = new ExpireTimeParser(props);
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();

        long millis = System.currentTimeMillis();
        assertEquals(Long.valueOf(millis),
                parser.parse(mapper.readTree(String.valueOf(millis))));
        assertEquals(Long.valueOf(1_700_000_000_000L),
                parser.parse(mapper.readTree("1700000000")));
        assertEquals(Long.valueOf(1_700_000_000_000L),
                parser.parse(mapper.readTree("\"2023-11-14T22:13:20Z\"")));
        assertNull(parser.parse(mapper.readTree("\"\"")));
        assertNull(parser.parse(mapper.readTree("null")));
    }
}
