package local.aix.totp;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.common.BitMatrix;
import local.aix.totp.service.QrCodeService;
import local.aix.totp.service.TotpService;
import org.junit.jupiter.api.Test;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class QrCodeServiceTest {
    // previewUri only uses TotpService's static parsing helpers.
    private final QrCodeService service = new QrCodeService(new TotpService(null, null));

    @Test
    void decodesOtpauthUriFromQr() throws Exception {
        String uri = "otpauth://totp/GitHub:demo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
                + "&digits=8&period=60&algorithm=SHA256";
        QrCodeService.Parsed parsed = service.parse(qrPng(uri));
        assertEquals("URI", parsed.type());
        assertEquals(uri, parsed.uri());
        assertNull(parsed.secret());
        assertEquals("GitHub", parsed.issuer());
        assertEquals("demo", parsed.label());
        assertEquals(8, parsed.digits());
        assertEquals(60, parsed.period());
        assertEquals("SHA256", parsed.algorithm());
    }

    @Test
    void decodesPlainBase32SecretFromQr() throws Exception {
        String secret = "JBSWY3DPEHPK3PXP";
        QrCodeService.Parsed parsed = service.parse(qrPng(secret));
        assertEquals("SECRET", parsed.type());
        assertEquals(secret, parsed.secret());
        assertNull(parsed.uri());
        assertEquals(6, parsed.digits());
        assertEquals(30, parsed.period());
        assertEquals("SHA1", parsed.algorithm());
    }

    @Test
    void rejectsImageWithoutQrCode() throws Exception {
        BufferedImage blank = new BufferedImage(160, 160, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(blank, "png", out);
        assertThrows(IllegalArgumentException.class, () -> service.parse(out.toByteArray()));
    }

    private static byte[] qrPng(String text) throws Exception {
        int size = 320;
        BitMatrix matrix = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size,
                Map.of(EncodeHintType.CHARACTER_SET, "UTF-8"));
        BufferedImage image = new BufferedImage(size, size, BufferedImage.TYPE_INT_RGB);
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                image.setRGB(x, y, matrix.get(x, y) ? 0xFF000000 : 0xFFFFFFFF);
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ImageIO.write(image, "png", out);
        return out.toByteArray();
    }
}
