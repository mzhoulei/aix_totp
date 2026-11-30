package local.aix.totp.service;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.NotFoundException;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import org.springframework.stereotype.Service;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Decodes a TOTP QR image completely in memory. The uploaded bytes and pixel
 * buffer are wiped as soon as decoding finishes; nothing is written to disk or
 * persisted in the database.
 */
@Service
public class QrCodeService {
    private static final int MAX_IMAGE_BYTES = 2 * 1024 * 1024;
    private static final int MAX_DIMENSION = 4096;
    private static final int MAX_TEXT_LENGTH = 4096;

    private final TotpService totp;

    public QrCodeService(TotpService totp) {
        this.totp = totp;
    }

    /** type is either URI (otpauth:// link) or SECRET (plain Base32 text). */
    public record Parsed(String type, String uri, String secret, String label, String issuer,
                         String algorithm, int digits, int period) {
    }

    public Parsed parse(byte[] image) {
        if (image == null || image.length == 0) {
            throw new IllegalArgumentException("请先选择二维码图片");
        }
        if (image.length > MAX_IMAGE_BYTES) {
            throw new IllegalArgumentException("二维码图片不能超过 2MB");
        }

        try {
            BufferedImage buffered;
            try {
                buffered = ImageIO.read(new ByteArrayInputStream(image));
            } catch (IOException e) {
                throw new IllegalArgumentException("读取二维码图片失败，请重新上传");
            }
            if (buffered == null) {
                throw new IllegalArgumentException("无法识别图片格式，请上传 PNG 或 JPG 二维码");
            }
            int width = buffered.getWidth();
            int height = buffered.getHeight();
            if (width <= 0 || height <= 0 || width > MAX_DIMENSION || height > MAX_DIMENSION) {
                throw new IllegalArgumentException("图片尺寸无效或过大（最大 4096 × 4096）");
            }

            int[] pixels = buffered.getRGB(0, 0, width, height, null, 0, width);
            try {
                return decode(pixels, width, height);
            } finally {
                Arrays.fill(pixels, 0);
            }
        } finally {
            Arrays.fill(image, (byte) 0);
        }
    }

    private Parsed decode(int[] pixels, int width, int height) {
        RGBLuminanceSource source = new RGBLuminanceSource(width, height, pixels);
        BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
        Map<DecodeHintType, Object> hints = new HashMap<>();
        hints.put(DecodeHintType.POSSIBLE_FORMATS, List.of(BarcodeFormat.QR_CODE));
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);

        Result result;
        try {
            result = new MultiFormatReader().decode(bitmap, hints);
        } catch (NotFoundException e) {
            throw new IllegalArgumentException("未识别到二维码，请使用清晰、完整的二维码图片");
        }
        String text = result.getText() == null ? "" : result.getText().trim();
        if (text.isEmpty()) {
            throw new IllegalArgumentException("二维码内容为空，请重新生成");
        }
        if (text.length() > MAX_TEXT_LENGTH) {
            throw new IllegalArgumentException("二维码内容过长，无法导入");
        }
        return interpret(text);
    }

    private Parsed interpret(String text) {
        if (text.toLowerCase(Locale.ROOT).startsWith("otpauth://")) {
            TotpService.UriPreview preview = totp.previewUri(text);
            return new Parsed("URI", text, null, preview.label(), preview.issuer(),
                    preview.algorithm(), preview.digits(), preview.period());
        }

        byte[] decoded;
        try {
            decoded = Base32.decode(text);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("二维码内容不是 otpauth 链接，也不是有效的 Base32 密钥");
        }
        Arrays.fill(decoded, (byte) 0);
        String secret = text.toUpperCase(Locale.ROOT).replaceAll("[\\s-]", "").replaceAll("=+$", "");
        return new Parsed("SECRET", null, secret, "", "", "SHA1", 6, 30);
    }
}
